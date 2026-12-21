import {
  Area,
  AreaChart,
  Bar,
  BarChart,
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
  IOC_TYPE_COLORS,
  IOC_TYPE_LABELS,
  REPUTATION_COLORS,
  REPUTATION_LABELS,
  REPUTATION_SWATCH_CLASSES,
  SOC_COLORS,
} from '../../config/theme';
import type {
  ThreatIndicatorType,
  ThreatIntelligenceWorkspaceSummary,
  ThreatReputation,
} from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import { EmptyState } from '../ui/StateViews';

interface ThreatIntelAnalyticsSectionProps {
  summary: ThreatIntelligenceWorkspaceSummary;
  selectedReputation: string;
  selectedType: string;
  selectedSource: string;
  onSelectReputation: (reputation: ThreatReputation) => void;
  onSelectType: (type: ThreatIndicatorType) => void;
  onSelectSource: (source: string) => void;
}

interface TooltipPayloadItem {
  name?: string;
  value?: number;
}

function IntelChartTooltip({
  active,
  payload,
  label,
}: {
  active?: boolean;
  payload?: TooltipPayloadItem[];
  label?: string;
}) {
  if (!active || !payload || payload.length === 0) {
    return null;
  }
  return (
    <div className="bg-[#0B1220] border border-[#263449] rounded-md px-3 py-2 text-xs shadow-lg font-mono tabular-nums">
      {label && <p className="text-[#E6EDF7] mb-1">{label}</p>}
      <div className="space-y-0.5">
        {payload.map((entry, idx) => (
          <div key={idx} className="flex items-center justify-between gap-4">
            <span className="text-[#94A3B8]">{entry.name}</span>
            <span className="text-[#E6EDF7] font-semibold">{entry.value}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

const REPUTATION_ORDER: ThreatReputation[] = [
  'malicious',
  'suspicious',
  'clean',
  'unknown',
];

export function ThreatIntelAnalyticsSection({
  summary,
  selectedReputation,
  selectedType,
  selectedSource,
  onSelectReputation,
  onSelectType,
  onSelectSource,
}: ThreatIntelAnalyticsSectionProps) {
  const reputationData = REPUTATION_ORDER.map((rep) => {
    const match = summary.byReputation.find((r) => r.reputation === rep);
    return {
      reputation: rep,
      label: REPUTATION_LABELS[rep],
      count: match?.count ?? 0,
      color: REPUTATION_COLORS[rep],
    };
  });
  const nonZeroRep = reputationData.filter((r) => r.count > 0);

  const typeData = summary.byType.map((entry) => ({
    type: entry.type,
    label: IOC_TYPE_LABELS[entry.type] ?? entry.type.toUpperCase(),
    count: entry.count,
    color: IOC_TYPE_COLORS[entry.type] ?? SOC_COLORS.externalIntel,
  }));

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
      {/* Reputation Distribution */}
      <ContentPanel
        className="lg:col-span-4"
        title="Reputation Distribution"
        description="Click a classification tier to filter the IOC table."
      >
        {summary.totalIndicators === 0 ? (
          <EmptyState title="No indicators" description="Add an IOC to view metrics." />
        ) : (
          <div className="space-y-3">
            <div className="h-36 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={nonZeroRep}
                    dataKey="count"
                    nameKey="label"
                    cx="50%"
                    cy="50%"
                    innerRadius={36}
                    outerRadius={56}
                    paddingAngle={2}
                    stroke="#111C2E"
                    strokeWidth={2}
                  >
                    {nonZeroRep.map((entry) => (
                      <Cell key={entry.reputation} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip content={<IntelChartTooltip />} />
                </PieChart>
              </ResponsiveContainer>
            </div>

            <div className="divide-y divide-[#263449]">
              {reputationData.map((item) => {
                const isSelected = selectedReputation === item.reputation;
                const pct =
                  summary.totalIndicators > 0
                    ? Math.round((item.count / summary.totalIndicators) * 100)
                    : 0;
                return (
                  <button
                    key={item.reputation}
                    type="button"
                    onClick={() => onSelectReputation(item.reputation)}
                    className={`w-full py-1.5 px-2 flex items-center justify-between text-xs rounded transition-colors cursor-pointer ${
                      isSelected ? 'bg-[#D946EF]/15' : 'hover:bg-[#19263D]/45'
                    }`}
                  >
                    <div className="flex items-center gap-2">
                      <span
                        className={`w-2 h-2 rounded-sm shrink-0 ${
                          REPUTATION_SWATCH_CLASSES[item.reputation]
                        }`}
                        aria-hidden="true"
                      />
                      <span
                        className={
                          isSelected ? 'text-[#D946EF] font-medium' : 'text-[#E6EDF7]'
                        }
                      >
                        {item.label}
                      </span>
                    </div>
                    <span className="font-mono tabular-nums text-[#94A3B8]">
                      <span className="text-[#E6EDF7] font-semibold">{item.count}</span> ({pct}%)
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        )}
      </ContentPanel>

      {/* Indicator-Type Distribution */}
      <ContentPanel
        className="lg:col-span-4"
        title="Indicator-Type Distribution"
        description="Coverage across IPv4, IPv6, domains, URLs, MD5, SHA-1, SHA-256, and CVEs."
      >
        <div className="space-y-3">
          <div className="h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={typeData}
                margin={{ top: 8, right: 8, left: -20, bottom: 0 }}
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
                <Tooltip content={<IntelChartTooltip />} />
                <Bar dataKey="count" name="Indicators" radius={[4, 4, 0, 0]}>
                  {typeData.map((entry) => (
                    <Cell key={entry.type} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>

          <div className="grid grid-cols-2 gap-1.5 pt-2 border-t border-[#263449] text-xs">
            {typeData.map((item) => {
              const isSelected = selectedType === item.type;
              return (
                <button
                  key={item.type}
                  type="button"
                  onClick={() => onSelectType(item.type)}
                  className={`px-2 py-1 rounded border flex items-center justify-between gap-2 transition-colors cursor-pointer ${
                    isSelected
                      ? 'bg-[#D946EF]/15 border-[#D946EF]/50 text-[#D946EF]'
                      : 'bg-[#0B1220] border-[#263449] text-[#E6EDF7] hover:border-[#D946EF]/40'
                  }`}
                >
                  <span className="truncate">{item.label}</span>
                  <span className="font-mono tabular-nums text-[#94A3B8] font-semibold">
                    {item.count}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      </ContentPanel>

      {/* Intelligence-Source Distribution */}
      <ContentPanel
        className="lg:col-span-4"
        title="Intelligence-Source Distribution"
        description="Provenance feeds contributing simulated indicators. Click a feed to filter."
      >
        <div className="space-y-2 max-h-64 overflow-y-auto pr-1 text-xs">
          {summary.bySource.map((entry) => {
            const isSelected = selectedSource === entry.source;
            const pct =
              summary.totalIndicators > 0
                ? Math.round((entry.count / summary.totalIndicators) * 100)
                : 0;
            return (
              <button
                key={entry.source}
                type="button"
                onClick={() => onSelectSource(entry.source)}
                className={`w-full p-2.5 rounded border text-left transition-colors cursor-pointer ${
                  isSelected
                    ? 'bg-[#D946EF]/15 border-[#D946EF]/50'
                    : 'bg-[#0B1220] border-[#263449] hover:border-[#D946EF]/40'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={`truncate font-medium ${
                      isSelected ? 'text-[#D946EF]' : 'text-[#E6EDF7]'
                    }`}
                  >
                    {entry.source}
                  </span>
                  <span className="font-mono tabular-nums text-[#94A3B8] shrink-0">
                    <span className="text-[#E6EDF7] font-semibold">{entry.count}</span> ({pct}%)
                  </span>
                </div>
              </button>
            );
          })}
        </div>
      </ContentPanel>

      {/* Threat Intelligence Activity Over Time */}
      <ContentPanel
        className="lg:col-span-12"
        title="Threat Intelligence Activity Over Time"
        description="Chronological IOC last-seen activity partitioned by reputation verdict."
        actions={
          <div className="flex items-center gap-3 text-[11px] font-mono">
            <span className="text-[#EF4444]">Malicious</span>
            <span className="text-[#F97316]">Suspicious</span>
            <span className="text-[#22C55E]">Clean</span>
            <span className="text-[#94A3B8]">Unknown</span>
          </div>
        }
      >
        <div className="h-48 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart
              data={summary.activityOverTime}
              margin={{ top: 8, right: 12, left: -16, bottom: 0 }}
            >
              <CartesianGrid stroke="#263449" strokeDasharray="3 3" vertical={false} />
              <XAxis
                dataKey="date"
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
              <Tooltip content={<IntelChartTooltip />} />
              <Area
                type="monotone"
                dataKey="malicious"
                name="Malicious"
                stackId="1"
                stroke={REPUTATION_COLORS.malicious}
                fill={REPUTATION_COLORS.malicious}
                fillOpacity={0.28}
              />
              <Area
                type="monotone"
                dataKey="suspicious"
                name="Suspicious"
                stackId="1"
                stroke={REPUTATION_COLORS.suspicious}
                fill={REPUTATION_COLORS.suspicious}
                fillOpacity={0.24}
              />
              <Area
                type="monotone"
                dataKey="clean"
                name="Clean"
                stackId="1"
                stroke={REPUTATION_COLORS.clean}
                fill={REPUTATION_COLORS.clean}
                fillOpacity={0.22}
              />
              <Area
                type="monotone"
                dataKey="unknown"
                name="Unknown"
                stackId="1"
                stroke={REPUTATION_COLORS.unknown}
                fill={REPUTATION_COLORS.unknown}
                fillOpacity={0.2}
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </ContentPanel>
    </div>
  );
}
