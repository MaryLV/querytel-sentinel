import {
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
  INCIDENT_STATUS_COLORS,
  INCIDENT_STATUS_LABELS,
  SEVERITY_COLORS,
  SEVERITY_SWATCH_CLASSES,
} from '../../config/theme';
import type {
  IncidentStatus,
  IncidentWorkspaceSummary,
  SeverityLevel,
} from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import { EmptyState } from '../ui/StateViews';

interface IncidentAnalyticsSectionProps {
  summary: IncidentWorkspaceSummary;
  selectedStatus: string;
  selectedSeverity: string;
  onSelectStatus: (status: IncidentStatus) => void;
  onSelectSeverity: (severity: SeverityLevel) => void;
}

interface TooltipPayloadItem {
  name?: string;
  value?: number;
}

function IncidentChartTooltip({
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

const SEVERITY_ORDER: Array<Exclude<SeverityLevel, 'info'>> = [
  'critical',
  'high',
  'medium',
  'low',
];

const STATUS_ORDER: IncidentStatus[] = [
  'new',
  'open',
  'investigating',
  'containment',
  'eradication',
  'recovery',
  'resolved',
  'closed',
];

export function IncidentAnalyticsSection({
  summary,
  selectedStatus,
  selectedSeverity,
  onSelectStatus,
  onSelectSeverity,
}: IncidentAnalyticsSectionProps) {
  const severityData = SEVERITY_ORDER.map((severity) => {
    const match = summary.bySeverity.find((item) => item.severity === severity);
    return {
      severity,
      label: severity.charAt(0).toUpperCase() + severity.slice(1),
      count: match?.count ?? 0,
      color: SEVERITY_COLORS[severity],
    };
  });
  const nonZeroSeverity = severityData.filter((item) => item.count > 0);
  const totalSeverity = severityData.reduce((acc, item) => acc + item.count, 0);

  const statusData = STATUS_ORDER.map((status) => {
    const match = summary.byStatus.find((item) => item.status === status);
    return {
      status,
      label: INCIDENT_STATUS_LABELS[status],
      count: match?.count ?? 0,
      color: INCIDENT_STATUS_COLORS[status],
    };
  });

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
      <ContentPanel
        className="lg:col-span-4"
        title="Incident Severity Distribution"
        description="Click a severity tier below to filter the active queue."
      >
        {totalSeverity === 0 ? (
          <EmptyState
            title="No incidents in current scope"
            description="Reset filters to inspect incident severity metrics."
          />
        ) : (
          <div className="space-y-3">
            <div className="h-36 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={nonZeroSeverity}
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
                    {nonZeroSeverity.map((entry) => (
                      <Cell key={entry.severity} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip content={<IncidentChartTooltip />} />
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="divide-y divide-[#263449]">
              {severityData.map((item) => {
                const isSelected = selectedSeverity === item.severity;
                const pct =
                  totalSeverity > 0 ? Math.round((item.count / totalSeverity) * 100) : 0;
                return (
                  <button
                    key={item.severity}
                    type="button"
                    onClick={() => onSelectSeverity(item.severity)}
                    className={`w-full py-1.5 px-2 flex items-center justify-between text-xs rounded transition-colors cursor-pointer ${
                      isSelected ? 'bg-[#38BDF8]/12' : 'hover:bg-[#19263D]/45'
                    }`}
                  >
                    <div className="flex items-center gap-2">
                      <span
                        className={`w-2 h-2 rounded-sm shrink-0 ${SEVERITY_SWATCH_CLASSES[item.severity]}`}
                        aria-hidden="true"
                      />
                      <span
                        className={
                          isSelected ? 'text-[#38BDF8] font-medium' : 'text-[#E6EDF7]'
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

      <ContentPanel
        className="lg:col-span-8"
        title="Incident Lifecycle Status Distribution"
        description="Distribution across all eight SOC lifecycle phases. Click a status chip below to filter."
      >
        <div className="space-y-4">
          <div className="h-48 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={statusData}
                margin={{ top: 8, right: 12, left: -18, bottom: 0 }}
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
                <Tooltip content={<IncidentChartTooltip />} />
                <Bar dataKey="count" name="Incidents" radius={[4, 4, 0, 0]}>
                  {statusData.map((entry) => (
                    <Cell key={entry.status} fill={entry.color} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-2 border-t border-[#263449]">
            {statusData.map((entry) => {
              const isSelected = selectedStatus === entry.status;
              return (
                <button
                  key={entry.status}
                  type="button"
                  onClick={() => onSelectStatus(entry.status)}
                  className={`px-2.5 py-1.5 rounded border text-left text-xs transition-colors cursor-pointer flex items-center justify-between gap-2 ${
                    isSelected
                      ? 'bg-[#38BDF8]/12 border-[#38BDF8]/50 text-[#38BDF8]'
                      : 'bg-[#0B1220] border-[#263449] text-[#E6EDF7] hover:border-[#38BDF8]/35'
                  }`}
                >
                  <span className="truncate">{entry.label}</span>
                  <span className="font-mono tabular-nums text-[#94A3B8] font-semibold">
                    {entry.count}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
      </ContentPanel>
    </div>
  );
}
