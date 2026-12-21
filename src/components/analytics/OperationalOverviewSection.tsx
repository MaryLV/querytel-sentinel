import {
  Activity,
  ArrowUpRight,
  Database,
  FileWarning,
  Globe2,
  ListChecks,
  Radar,
} from 'lucide-react';
import type { ModuleId, OperationalOverview } from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import { OriginLabel } from '../ui/StatusIndicators';

interface OperationalOverviewSectionProps {
  overview: OperationalOverview;
  originScope?: 'ALL' | 'SIMULATED' | 'PUBLIC_DATASET' | 'OTHER';
  onNavigate?: (moduleId: ModuleId) => void;
}

export function OperationalOverviewSection({
  overview,
  originScope = 'SIMULATED',
  onNavigate,
}: OperationalOverviewSectionProps) {
  const { investigationProgress } = overview;
  const isHistorical = originScope === 'PUBLIC_DATASET';
  const showPartitionLimitationNote = originScope === 'PUBLIC_DATASET' || originScope === 'ALL';

  const kpis: Array<{
    label: string;
    value: string;
    subtext: string;
    valueClass: string;
    icon: typeof Activity;
    iconClass: string;
    targetModule: ModuleId;
  }> = [
    {
      label: isHistorical ? 'Historical Advisory Incidents' : 'Active Incidents',
      value: String(overview.activeIncidents),
      subtext: isHistorical
        ? `${overview.criticalAndHighActiveIncidents} critical/high advisory dossiers (not live)`
        : `${overview.criticalAndHighActiveIncidents} critical or high priority`,
      valueClass:
        overview.criticalAndHighActiveIncidents > 0 ? 'text-[#EF4444]' : 'text-[#22C55E]',
      icon: FileWarning,
      iconClass: isHistorical ? 'text-[#F59E0B]' : 'text-[#F97316]',
      targetModule: 'incident-investigation',
    },
    {
      label: isHistorical ? 'Historical Dataset Events' : 'Telemetry Events',
      value: String(overview.totalEventsInScope),
      subtext: `${overview.blockedEventsCount} blocked dispositions`,
      valueClass: isHistorical ? 'text-[#F59E0B]' : 'text-[#38BDF8]',
      icon: Activity,
      iconClass: isHistorical ? 'text-[#F59E0B]' : 'text-[#38BDF8]',
      targetModule: isHistorical ? 'threat-detection' : 'dashboard',
    },
    {
      label: isHistorical ? 'Historical Detections' : 'Active Detections',
      value: String(overview.activeDetectionsCount),
      subtext: isHistorical
        ? 'Rule matches on imported public datasets'
        : `${overview.enabledRulesCount}/${overview.totalRulesCount} rules enabled`,
      valueClass: 'text-[#A78BFA]',
      icon: Radar,
      iconClass: 'text-[#A78BFA]',
      targetModule: 'threat-detection',
    },
    {
      label: 'Malicious IOCs',
      value: String(overview.maliciousIndicatorsCount),
      subtext: `${overview.indicatorsLinkedToIncidentsCount} linked to incidents`,
      valueClass: 'text-[#D946EF]',
      icon: Globe2,
      iconClass: 'text-[#D946EF]',
      targetModule: 'threat-intelligence',
    },
    {
      label: 'Investigation Progress',
      value: `${investigationProgress.completedTasks}/${investigationProgress.totalTasks}`,
      subtext: `${investigationProgress.completedWorkflowPhases}/${investigationProgress.totalWorkflowPhases} workflow decisions · ${investigationProgress.totalNotes} notes`,
      valueClass: 'text-[#22C55E]',
      icon: ListChecks,
      iconClass: 'text-[#22C55E]',
      targetModule: 'incident-investigation',
    },
  ];

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
        {kpis.map((item) => {
          const Icon = item.icon;
          return (
            <button
              key={item.label}
              type="button"
              onClick={() => onNavigate?.(item.targetModule)}
              className="text-left p-4 bg-[#111C2E] hover:bg-[#19263D]/70 border border-[#263449] rounded-md transition-colors cursor-pointer group"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-[#94A3B8]">{item.label}</span>
                <Icon className={`w-4 h-4 ${item.iconClass}`} aria-hidden="true" />
              </div>
              <div className="flex items-baseline justify-between mt-2">
                <span className={`font-mono text-2xl font-semibold tabular-nums ${item.valueClass}`}>
                  {item.value}
                </span>
                <ArrowUpRight
                  className="w-3.5 h-3.5 text-[#94A3B8] opacity-60 group-hover:opacity-100 group-hover:text-[#38BDF8] transition-opacity"
                  aria-hidden="true"
                />
              </div>
              <p className="text-[11px] text-[#94A3B8] mt-1 font-mono tabular-nums">
                {item.subtext}
              </p>
            </button>
          );
        })}
      </div>

      <ContentPanel
        title="Data Source Health & Measurement Methodology"
        description={overview.methodologyNote}
      >
        <div className="space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            {overview.dataSourceHealth.map((source) => (
              <div
                key={source.origin}
                className="p-3.5 rounded-md bg-[#0B1220] border border-[#263449] flex flex-col justify-between gap-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Database className="w-3.5 h-3.5 text-[#06B6D4]" aria-hidden="true" />
                    <span className="font-medium text-[#E6EDF7]">{source.label}</span>
                  </div>
                  <OriginLabel origin={source.origin} />
                </div>
                <p className="text-[#94A3B8] leading-relaxed">{source.description}</p>
                <div className="flex items-center justify-between pt-1 border-t border-[#263449]/70 font-mono tabular-nums">
                  <span className={source.active ? 'text-[#22C55E]' : 'text-[#94A3B8]'}>
                    {source.active ? 'Active Partition' : 'Standby / Empty'}
                  </span>
                  <span className="text-[#E6EDF7] font-semibold">{source.recordCount} records</span>
                </div>
              </div>
            ))}
          </div>

          {showPartitionLimitationNote && (
            <p className="text-[11px] text-[#94A3B8] px-3 py-2 rounded-md bg-[#0B1220] border border-[#F59E0B]/30">
              <span className="font-mono text-[#F59E0B] font-medium">API Scope Note:</span>{' '}
              The backend <span className="font-mono">GET /api/v1/analytics</span>{' '}
              <span className="font-mono">dataSourceHealth</span> breakdown currently reports
              SIMULATED, LOCAL_TELEMETRY, and EXTERNAL_THREAT_INTEL partitions and does not return a
              dedicated PUBLIC_DATASET partition count. Inspect recorded public dataset imports in
              the Dataset Imports workspace.
            </p>
          )}
        </div>
      </ContentPanel>
    </div>
  );
}
