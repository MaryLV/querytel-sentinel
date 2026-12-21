import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ContentPanel } from '../ui/ContentPanel';
import { EmptyState } from '../ui/StateViews';
import type { FirewallActivitySummary } from '../../utils/dashboardMetrics';

interface FirewallActivityPanelProps {
  summary: FirewallActivitySummary;
}

function FirewallTooltip({
  active,
  payload,
  label,
}: {
  active?: boolean;
  payload?: Array<{ name?: string; value?: number }>;
  label?: string;
}) {
  if (!active || !payload || payload.length === 0) {
    return null;
  }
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

export function FirewallActivityPanel({ summary }: FirewallActivityPanelProps) {
  return (
    <ContentPanel
      title="Simulated Firewall Activity"
      description="Derived from simulated event dispositions and network IOC records. No live firewall appliance is connected."
      actions={
        <span className="font-mono text-[11px] text-[#06B6D4] whitespace-nowrap">
          SIMULATED TELEMETRY
        </span>
      }
    >
      <div className="space-y-5">
        <div className="grid grid-cols-3 gap-3 pb-4 border-b border-[#263449]">
          <div>
            <span className="text-[11px] text-[#94A3B8] block">Allowed (Sim.)</span>
            <span className="font-mono text-lg font-semibold text-[#22C55E] tabular-nums mt-0.5 block">
              {summary.allowedCount}
            </span>
          </div>
          <div>
            <span className="text-[11px] text-[#94A3B8] block">Blocked (Sim.)</span>
            <span className="font-mono text-lg font-semibold text-[#F43F5E] tabular-nums mt-0.5 block">
              {summary.blockedCount}
            </span>
          </div>
          <div>
            <span className="text-[11px] text-[#94A3B8] block">Suspicious Indicators</span>
            <span className="font-mono text-lg font-semibold text-[#F97316] tabular-nums mt-0.5 block">
              {summary.suspiciousTrafficCount}
            </span>
            <span className="text-[10px] font-mono text-[#D946EF]">
              + {summary.networkIndicatorsCount} IP/Domain IOCs
            </span>
          </div>
        </div>

        {summary.trafficSeries.length === 0 ? (
          <EmptyState
            title="No simulated firewall traffic in range"
            description="Select a broader time window to inspect allowed and blocked simulated traffic."
          />
        ) : (
          <div className="h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={summary.trafficSeries}
                margin={{ top: 4, right: 8, left: -20, bottom: 0 }}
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
                  tick={{ fill: '#94A3B8', fontSize: 10 }}
                  axisLine={false}
                  tickLine={false}
                  allowDecimals={false}
                />
                <Tooltip content={<FirewallTooltip />} />
                <Bar dataKey="allowed" name="Allowed" stackId="fw" fill="#22C55E" />
                <Bar dataKey="blocked" name="Blocked" stackId="fw" fill="#F43F5E" />
                <Bar
                  dataKey="flagged"
                  name="Flagged"
                  stackId="fw"
                  fill="#F97316"
                  radius={[3, 3, 0, 0]}
                />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>
    </ContentPanel>
  );
}
