import { ArrowRight } from 'lucide-react';
import type { Incident } from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import { EmptyState } from '../ui/StateViews';
import { OriginLabel, SeverityIndicator } from '../ui/StatusIndicators';

interface CriticalIncidentsPanelProps {
  incidents: Incident[];
  onInspectIncident: (incidentId: string) => void;
  onOpenAllIncidents: () => void;
}

export function CriticalIncidentsPanel({
  incidents,
  onInspectIncident,
  onOpenAllIncidents,
}: CriticalIncidentsPanelProps) {
  return (
    <ContentPanel
      title="Critical & High Incident Highlights"
      description="Prioritized active incidents from the simulated triage queue. Click any entry to open its investigation dossier."
      actions={
        <button
          type="button"
          onClick={onOpenAllIncidents}
          className="inline-flex items-center gap-1 text-xs font-medium text-[#38BDF8] hover:text-[#E6EDF7] cursor-pointer whitespace-nowrap"
        >
          <span>All Incidents</span>
          <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
        </button>
      }
      noPadding
    >
      {incidents.length === 0 ? (
        <EmptyState
          title="No active simulated incidents"
          description="All simulated incidents in the repository are currently resolved or closed."
        />
      ) : (
        <div className="divide-y divide-[#263449]">
          {incidents.map((incident) => (
            <button
              key={incident.id}
              type="button"
              onClick={() => onInspectIncident(incident.id)}
              className="w-full text-left px-5 py-4 hover:bg-[#19263D]/45 transition-colors cursor-pointer group"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs mb-1.5">
                <div className="flex items-center gap-2 font-mono text-[#94A3B8]">
                  <span className="text-[#E6EDF7]">{incident.id}</span>
                  <span className="text-[#263449]" aria-hidden="true">
                    ·
                  </span>
                  <OriginLabel origin={incident.origin} />
                </div>
                <SeverityIndicator severity={incident.severity} />
              </div>

              <div className="flex items-start justify-between gap-3">
                <p className="text-sm font-medium text-[#E6EDF7] group-hover:text-[#38BDF8] transition-colors">
                  {incident.title}
                </p>
                <ArrowRight
                  className="w-4 h-4 text-[#94A3B8] group-hover:text-[#38BDF8] shrink-0 mt-0.5 transition-colors"
                  aria-hidden="true"
                />
              </div>

              <div className="mt-2 flex flex-wrap items-center gap-3 text-[11px] font-mono tabular-nums text-[#94A3B8]">
                <span className="capitalize">Status: {incident.status}</span>
                <span aria-hidden="true">·</span>
                <span>Risk: {incident.riskScore}/100</span>
                <span aria-hidden="true">·</span>
                <span>
                  Updated {new Date(incident.updatedAt).toISOString().slice(0, 16).replace('T', ' ')} UTC
                </span>
              </div>
            </button>
          ))}
        </div>
      )}
    </ContentPanel>
  );
}
