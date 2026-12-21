import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  DETECTION_CATEGORY_COLORS,
  DETECTION_CATEGORY_LABELS,
  SEVERITY_COLORS,
  SEVERITY_SWATCH_CLASSES,
} from '../../config/theme';
import type {
  DetectionCategory,
  DetectionWorkspaceSummary,
  SeverityLevel,
} from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import { EmptyState } from '../ui/StateViews';

interface DetectionAnalyticsSectionProps {
  summary: DetectionWorkspaceSummary;
  selectedCategory: string;
  onSelectCategory: (category: DetectionCategory) => void;
}

interface ChartTooltipProps {
  active?: boolean;
  payload?: Array<{ name?: string; value?: number }>;
  label?: string;
}

function DetectionChartTooltip({ active, payload, label }: ChartTooltipProps) {
  if (!active || !payload || payload.length === 0) {
    return null;
  }
  return (
    <div className="bg-[#0B1220] border border-[#263449] rounded-md px-3 py-2 text-xs shadow-lg font-mono tabular-nums">
      {label && <p className="text-[#E6EDF7] mb-1">{label}</p>}
      <div className="space-y-0.5">
        {payload.map((entry, idx) => (
          <div key={idx} className="flex items-center justify-between gap-4">
            <span className="text-[#94A3B8] capitalize">{entry.name}</span>
            <span className="text-[#E6EDF7] font-semibold">{entry.value}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

const SEVERITY_ORDER: Array<Exclude<SeverityLevel, 'info'>> = [
  'critical',
  'high',
  'medium',
  'low',
];

export function DetectionAnalyticsSection({
  summary,
  selectedCategory,
  onSelectCategory,
}: DetectionAnalyticsSectionProps) {
  const severityData = SEVERITY_ORDER.map((severity) => {
    const match = summary.bySeverity.find((item) => item.severity === severity);
    return {
      severity,
      label: severity.charAt(0).toUpperCase() + severity.slice(1),
      count: match?.count ?? 0,
      color: SEVERITY_COLORS[severity],
    };
  });
  const nonZeroSeverityData = severityData.filter((s) => s.count > 0);
  const totalSeverityCount = severityData.reduce((acc, s) => acc + s.count, 0);
  const maxCategoryCount = Math.max(
    1,
    ...summary.byCategory.map((item) => item.count),
  );

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
      {/* Detection Trend */}
      <ContentPanel
        className="xl:col-span-5"
        title="Detection Activity Trend"
        description="Hourly detection triggers grouped by severity across the active filter window."
        actions={
          <div className="flex items-center gap-2.5 text-[11px] font-mono">
            <span className="text-[#EF4444]">Crit</span>
            <span className="text-[#F97316]">High</span>
            <span className="text-[#EAB308]">Med</span>
            <span className="text-[#3B82F6]">Low</span>
          </div>
        }
      >
        {summary.trendByWindow.length === 0 ? (
          <EmptyState
            title="No detections in trend window"
            description="Adjust filters or enable detection rules to inspect trigger trends."
          />
        ) : (
          <div className="h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart
                data={summary.trendByWindow}
                margin={{ top: 8, right: 8, left: -20, bottom: 0 }}
              >
                <CartesianGrid stroke="#263449" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="window"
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
                <Tooltip content={<DetectionChartTooltip />} />
                <Area
                  type="monotone"
                  dataKey="critical"
                  name="Critical"
                  stackId="1"
                  stroke={SEVERITY_COLORS.critical}
                  fill={SEVERITY_COLORS.critical}
                  fillOpacity={0.32}
                />
                <Area
                  type="monotone"
                  dataKey="high"
                  name="High"
                  stackId="1"
                  stroke={SEVERITY_COLORS.high}
                  fill={SEVERITY_COLORS.high}
                  fillOpacity={0.28}
                />
                <Area
                  type="monotone"
                  dataKey="medium"
                  name="Medium"
                  stackId="1"
                  stroke={SEVERITY_COLORS.medium}
                  fill={SEVERITY_COLORS.medium}
                  fillOpacity={0.25}
                />
                <Area
                  type="monotone"
                  dataKey="low"
                  name="Low"
                  stackId="1"
                  stroke={SEVERITY_COLORS.low}
                  fill={SEVERITY_COLORS.low}
                  fillOpacity={0.22}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
      </ContentPanel>

      {/* Severity Distribution */}
      <ContentPanel
        className="xl:col-span-3"
        title="Detection Severity"
        description={`Breakdown across ${totalSeverityCount} active detections.`}
      >
        {totalSeverityCount === 0 ? (
          <EmptyState
            title="No severity data"
            description="No detections match your current filter selection."
          />
        ) : (
          <div className="space-y-3">
            <div className="h-36 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={nonZeroSeverityData}
                    dataKey="count"
                    nameKey="label"
                    cx="50%"
                    cy="50%"
                    innerRadius={38}
                    outerRadius={58}
                    paddingAngle={2}
                    stroke="#111C2E"
                    strokeWidth={2}
                  >
                    {nonZeroSeverityData.map((entry) => (
                      <Cell key={entry.severity} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip content={<DetectionChartTooltip />} />
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="divide-y divide-[#263449]">
              {severityData.map((item) => {
                const pct =
                  totalSeverityCount > 0
                    ? Math.round((item.count / totalSeverityCount) * 100)
                    : 0;
                return (
                  <div
                    key={item.severity}
                    className="py-1.5 flex items-center justify-between text-xs"
                  >
                    <div className="flex items-center gap-2">
                      <span
                        className={`w-2 h-2 rounded-sm shrink-0 ${SEVERITY_SWATCH_CLASSES[item.severity]}`}
                        aria-hidden="true"
                      />
                      <span className="text-[#E6EDF7]">{item.label}</span>
                    </div>
                    <span className="font-mono tabular-nums text-[#94A3B8]">
                      <span className="text-[#E6EDF7] font-semibold">{item.count}</span> ({pct}%)
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </ContentPanel>

      {/* Detection Category Breakdown */}
      <ContentPanel
        className="xl:col-span-4"
        title="Detection Category Breakdown"
        description="Click any category to filter the detection queue."
      >
        <div className="space-y-2.5">
          {summary.byCategory.map((item) => {
            const isSelected = selectedCategory === item.category;
            const widthPct =
              item.count > 0 ? Math.max(12, Math.round((item.count / maxCategoryCount) * 100)) : 0;
            const colorHex = DETECTION_CATEGORY_COLORS[item.category];
            return (
              <button
                key={item.category}
                type="button"
                onClick={() => onSelectCategory(item.category)}
                className={`w-full text-left rounded px-2 py-1 transition-colors cursor-pointer ${
                  isSelected
                    ? 'bg-[#38BDF8]/12'
                    : 'hover:bg-[#19263D]/45'
                }`}
              >
                <div className="flex items-center justify-between text-xs mb-1">
                  <span
                    className={
                      isSelected ? 'text-[#38BDF8] font-medium' : 'text-[#E6EDF7]'
                    }
                  >
                    {DETECTION_CATEGORY_LABELS[item.category]}
                  </span>
                  <span className="font-mono tabular-nums text-[#94A3B8]">
                    {item.count}
                  </span>
                </div>
                <div className="h-1.5 w-full rounded-sm bg-[#0B1220] overflow-hidden">
                  {widthPct > 0 && (
                    <svg className="h-full w-full block" aria-hidden="true">
                      <rect
                        x="0"
                        y="0"
                        width={`${widthPct}%`}
                        height="100%"
                        fill={colorHex}
                        rx="1"
                      />
                    </svg>
                  )}
                </div>
              </button>
            );
          })}
        </div>
      </ContentPanel>
    </div>
  );
}
