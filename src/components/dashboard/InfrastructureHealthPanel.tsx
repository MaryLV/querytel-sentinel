import { CheckCircle2, Server, ShieldAlert } from 'lucide-react';
import type { PlatformHealth, SecurityEvent } from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import { OriginLabel } from '../ui/StatusIndicators';

interface InfrastructureHealthPanelProps {
  health: PlatformHealth | null;
  events: SecurityEvent[];
}

export function InfrastructureHealthPanel({
  health,
  events,
}: InfrastructureHealthPanelProps) {
  const uniqueSensors = new Set(events.map((event) => event.sensorId)).size;
  const uniqueHosts = new Set(events.map((event) => event.host)).size;
  const isOperational = health?.status === 'operational';

  return (
    <ContentPanel
      title="Infrastructure & API Health"
      description="Live Express API status paired with simulated sensor and host inventory counts."
      noPadding
    >
      <div className="divide-y divide-[#263449] text-xs">
        {/* Live Application API Health */}
        <div className="px-5 py-4 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="font-medium text-[#E6EDF7] flex items-center gap-2">
              <Server className="w-3.5 h-3.5 text-[#38BDF8]" aria-hidden="true" />
              <span>Sentinel Backend API (/api/v1/health)</span>
            </span>
            <span
              className={`inline-flex items-center gap-1.5 font-mono font-medium ${
                isOperational ? 'text-[#22C55E]' : 'text-[#F97316]'
              }`}
            >
              {isOperational ? (
                <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
              ) : (
                <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
              )}
              <span>{health ? health.status.toUpperCase() : 'UNKNOWN'}</span>
            </span>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#94A3B8]">
            <span>{health?.stage ?? 'Stage 2 Console'} · Node / Express Runtime</span>
            <span className="font-mono">
              Live Infra Monitoring: {health?.monitoringLiveInfrastructure ? 'Enabled' : 'Disabled'}
            </span>
          </div>
        </div>

        {/* Simulated Sensor Coverage */}
        <div className="px-5 py-4 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="font-medium text-[#E6EDF7]">Simulated Sensor Nodes</span>
            <OriginLabel origin="SIMULATED" />
          </div>
          <div className="flex items-center justify-between text-[#94A3B8] font-mono tabular-nums">
            <span>Distinct Sensor IDs in Dataset</span>
            <span className="text-[#E6EDF7] font-semibold">{uniqueSensors} simulated</span>
          </div>
          <div className="flex items-center justify-between text-[#94A3B8] font-mono tabular-nums">
            <span>Referenced Simulated Hosts</span>
            <span className="text-[#E6EDF7] font-semibold">{uniqueHosts} simulated</span>
          </div>
          <p className="text-[11px] text-[#94A3B8] pt-1 leading-relaxed">
            Simulated inventory derived from dataset fields. Querytel Sentinel does not monitor
            live servers, endpoints, or production networks in this stage.
          </p>
        </div>
      </div>
    </ContentPanel>
  );
}
