import { Activity, Link2, ShieldAlert, SlidersHorizontal } from 'lucide-react';
import type { DetectionWorkspaceSummary } from '../../shared/types/security';
import { KpiMetricCard } from '../dashboard/KpiMetricCard';

interface DetectionOverviewCardsProps {
  summary: DetectionWorkspaceSummary;
  activeOriginScope?: 'ALL' | 'SIMULATED' | 'PUBLIC_DATASET';
  onFilterCriticalHigh: () => void;
  onOpenRulesTab: () => void;
  onResetAllFilters: () => void;
}

export function DetectionOverviewCards({
  summary,
  activeOriginScope = 'ALL',
  onFilterCriticalHigh,
  onOpenRulesTab,
  onResetAllFilters,
}: DetectionOverviewCardsProps) {
  const isPublicDataset = activeOriginScope === 'PUBLIC_DATASET';
  const isSimulated = activeOriginScope === 'SIMULATED';
  const scopePrefix = isPublicDataset
    ? 'PUBLIC DATASET · Historical'
    : isSimulated
      ? 'SIMULATED'
      : 'ALL ORIGINS';

  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
      <KpiMetricCard
        title="Total Detections"
        value={summary.totalDetections}
        description={
          isPublicDataset
            ? `${summary.openCount} open historical dataset detections awaiting analyst review.`
            : `${summary.openCount} open awaiting analyst triage across active rules.`
        }
        originNote={`${scopePrefix} · Rule Engine`}
        tone="active"
        icon={Activity}
        onClick={onResetAllFilters}
        actionLabel="Show All"
      />

      <KpiMetricCard
        title="Critical & High Detections"
        value={summary.criticalAndHighCount}
        description={
          isPublicDataset
            ? 'High-priority historical public dataset detections flagged for advisory review.'
            : 'High-priority detections requiring rapid investigation or containment.'
        }
        originNote={`${scopePrefix} · Priority Queue`}
        tone={summary.criticalAndHighCount > 0 ? 'critical' : 'healthy'}
        icon={ShieldAlert}
        onClick={onFilterCriticalHigh}
        actionLabel="Filter Critical"
      />

      <KpiMetricCard
        title="Active Detection Rules"
        value={`${summary.activeRulesCount} / ${summary.totalRulesCount}`}
        description={
          isPublicDataset
            ? 'Deterministic rules evaluated across simulated telemetry and imported historical datasets.'
            : 'Deterministic rules actively evaluating simulated and imported telemetry streams.'
        }
        originNote={`${scopePrefix} · 10 Categories`}
        tone="ai"
        icon={SlidersHorizontal}
        onClick={onOpenRulesTab}
        actionLabel="Manage Rules"
      />

      <KpiMetricCard
        title="Linked Incidents & IOC Hits"
        value={`${summary.linkedIncidentsCount} inc · ${summary.iocMatchedDetectionsCount} IOC`}
        description={
          isPublicDataset
            ? 'Historical dataset detections linked to investigation dossiers or matched IOCs.'
            : 'Detections correlated with incidents and threat indicators.'
        }
        originNote={`${scopePrefix} · Cross-Module`}
        tone="externalIntel"
        icon={Link2}
      />
    </div>
  );
}
