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
import type { IncidentAnalyticsDetail, ModuleId } from '../../shared/types/security';
import {
  INCIDENT_CATEGORY_LABELS,
  INCIDENT_STATUS_COLORS,
  INCIDENT_STATUS_LABELS,
  INCIDENT_STATUS_TEXT_CLASSES,
  SEVERITY_TEXT_CLASSES,
} from '../../config/theme';
import { ContentPanel } from '../ui/ContentPanel';
import { EmptyState } from '../ui/StateViews';

interface TooltipPayloadItem {
  name?: string;
  value?: number;
}

function IncidentTooltip({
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

interface IncidentAnalyticsSectionProps {
  analytics: IncidentAnalyticsDetail;
  originScope?: 'ALL' | 'SIMULATED' | 'PUBLIC_DATASET' | 'OTHER';
  onNavigate?: (moduleId: ModuleId) => void;
}

export function IncidentAnalyticsSection({
  analytics,
  originScope = 'SIMULATED',
  onNavigate,
}: IncidentAnalyticsSectionProps) {
  const isHistorical = originScope === 'PUBLIC_DATASET';
  const statusChartData = analytics.byStatus.map((item) => ({
    status: item.status,
    label: INCIDENT_STATUS_LABELS[item.status],
    count: item.count,
  }));

  return (
    <ContentPanel
      title={
        isHistorical
          ? 'Historical Dataset Advisory Dossiers & Review Workload'
          : 'Incident Response & Workload Analytics'
      }
      description={
        isHistorical
          ? 'Advisory dossiers escalated from historical public dataset detections — for retrospective review, not live incident response.'
          : 'Incident lifecycle status, severity mix, analyst ownership load, and verified resolution durations.'
      }
      actions={
        <button
          type="button"
          onClick={() => onNavigate?.('incident-investigation')}
          className="inline-flex items-center gap-1 text-xs font-mono text-[#38BDF8] hover:underline cursor-pointer"
        >
          <span>Open Incident Queue</span>
          <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
        </button>
      }
    >
      <div className="space-y-6">
        <div className="grid grid-cols-2 lg:grid-cols-5 gap-4 pb-5 border-b border-[#263449] text-xs">
          <div>
            <span className="text-[#94A3B8] block">Total Incidents</span>
            <span className="font-mono text-xl font-semibold text-[#38BDF8] tabular-nums mt-1 block">
              {analytics.totalIncidents}
            </span>
          </div>
          <div>
            <span className="text-[#94A3B8] block">Active Incidents</span>
            <span className="font-mono text-xl font-semibold text-[#F97316] tabular-nums mt-1 block">
              {analytics.activeIncidents}
            </span>
          </div>
          <div>
            <span className="text-[#94A3B8] block">Critical &amp; High Active</span>
            <span className="font-mono text-xl font-semibold text-[#EF4444] tabular-nums mt-1 block">
              {analytics.criticalAndHighActive}
            </span>
          </div>
          <div>
            <span className="text-[#94A3B8] block">Resolved &amp; Closed</span>
            <span className="font-mono text-xl font-semibold text-[#22C55E] tabular-nums mt-1 block">
              {analytics.resolvedAndClosedCount}
            </span>
          </div>
          <div>
            <span className="text-[#94A3B8] block">Avg Resolution Time</span>
            <span className="font-mono text-xl font-semibold text-[#E6EDF7] tabular-nums mt-1 block">
              {analytics.avgResolutionMinutes !== null
                ? `${analytics.avgResolutionMinutes}m`
                : 'N/A'}
            </span>
            <span className="text-[10px] text-[#94A3B8] block mt-0.5 leading-snug">
              {analytics.resolutionTimeNote}
            </span>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div>
            <h3 className="text-xs font-medium text-[#94A3B8] mb-3">
              Incidents by Lifecycle Status
            </h3>
            {analytics.totalIncidents === 0 ? (
              <EmptyState
                title="No incidents in scope"
                description={
                  isHistorical
                    ? 'No historical public dataset advisory incidents match the selected filters.'
                    : 'No incidents match the selected filters.'
                }
              />
            ) : (
              <div className="h-52 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={statusChartData}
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
                    <Tooltip content={<IncidentTooltip />} />
                    <Bar dataKey="count" name="Incidents" radius={[4, 4, 0, 0]}>
                      {statusChartData.map((entry) => (
                        <Cell
                          key={entry.status}
                          fill={INCIDENT_STATUS_COLORS[entry.status]}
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
              Workload by SOC Analyst
            </h3>
            <div className="space-y-2.5">
              {analytics.workloadByAnalyst.map((row) => (
                <div
                  key={row.analystId}
                  className="p-3 rounded-md bg-[#0B1220] border border-[#263449] flex items-center justify-between gap-3 text-xs"
                >
                  <div>
                    <div className="text-[#E6EDF7] font-medium">{row.analystName}</div>
                    <div className="text-[11px] text-[#94A3B8] font-mono">{row.role}</div>
                  </div>
                  <div className="flex items-center gap-4 font-mono tabular-nums">
                    <span className="text-[#F97316]">{row.activeCount} active</span>
                    <span className="text-[#EF4444]">{row.criticalAndHighActive} C/H</span>
                    <span className="text-[#22C55E]">{row.resolvedCount} closed</span>
                    <span className="text-[#38BDF8] font-semibold">{row.totalCount} total</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs pt-2 border-t border-[#263449]">
          <div>
            <span className="text-[#94A3B8] block mb-2">Severity Breakdown</span>
            <div className="grid grid-cols-4 gap-2">
              {analytics.bySeverity.map((item) => (
                <div
                  key={item.severity}
                  className="p-2.5 rounded-md bg-[#0B1220] border border-[#263449] flex items-center justify-between"
                >
                  <span className="capitalize text-[#E6EDF7]">{item.severity}</span>
                  <span
                    className={`font-mono font-semibold tabular-nums ${
                      SEVERITY_TEXT_CLASSES[item.severity]
                    }`}
                  >
                    {item.count}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div>
            <span className="text-[#94A3B8] block mb-2">Incident Category Distribution</span>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
              {analytics.byCategory
                .filter((item) => item.count > 0)
                .map((item) => (
                  <div
                    key={item.category}
                    className="p-2.5 rounded-md bg-[#0B1220] border border-[#263449] flex items-center justify-between gap-2"
                  >
                    <span className="text-[#E6EDF7] truncate">
                      {INCIDENT_CATEGORY_LABELS[item.category]}
                    </span>
                    <span
                      className={`font-mono font-semibold tabular-nums ${
                        INCIDENT_STATUS_TEXT_CLASSES.open
                      }`}
                    >
                      {item.count}
                    </span>
                  </div>
                ))}
            </div>
          </div>
        </div>
      </div>
    </ContentPanel>
  );
}
