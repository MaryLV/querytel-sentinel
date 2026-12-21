import { CheckCircle2, Link2, ShieldAlert, Siren } from 'lucide-react';
import type { IncidentWorkspaceSummary } from '../../shared/types/security';
import { KpiMetricCard } from '../dashboard/KpiMetricCard';

interface IncidentOverviewCardsProps {
  summary: IncidentWorkspaceSummary;
  activeOriginScope?: 'ALL' | 'SIMULATED' | 'PUBLIC_DATASET';
  simulatedCount?: number;
  publicDatasetCount?: number;
  onFilterActive: () => void;
  onFilterCriticalHigh: () => void;
  onFilterResolvedClosed: () => void;
  onResetFilters: () => void;
}

export function IncidentOverviewCards({
  summary,
  activeOriginScope = 'ALL',
  simulatedCount,
  publicDatasetCount,
  onFilterActive,
  onFilterCriticalHigh,
  onFilterResolvedClosed,
  onResetFilters,
}: IncidentOverviewCardsProps) {
  const isPublicDataset = activeOriginScope === 'PUBLIC_DATASET';
  const isSimulated = activeOriginScope === 'SIMULATED';
  const scopePrefix = isPublicDataset
    ? 'PUBLIC DATASET · Historical'
    : isSimulated
      ? 'SIMULATED'
      : 'ALL ORIGINS';

  const hasSplitCounts =
    typeof simulatedCount === 'number' && typeof publicDatasetCount === 'number';
  const splitNote =
    activeOriginScope === 'ALL' && hasSplitCounts
      ? ` (${simulatedCount} simulated · ${publicDatasetCount} historical dataset)`
      : '';

  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
      <KpiMetricCard
        title={
          isPublicDataset
            ? 'Historical Dataset Incidents'
            : isSimulated
              ? 'Total Simulated Incidents'
              : 'Total Incidents in Scope'
        }
        value={summary.totalIncidents}
        description={
          isPublicDataset
            ? `${summary.activeCount} open historical advisory review dossier${summary.activeCount === 1 ? '' : 's'} (not live).`
            : `${summary.activeCount} active across investigation and response phases.${splitNote}`
        }
        originNote={`${scopePrefix} · Case Queue`}
        tone="active"
        icon={Siren}
        onClick={onResetFilters}
        actionLabel="Show All"
      />

      <KpiMetricCard
        title="Critical & High Active"
        value={summary.criticalAndHighCount}
        description={
          isPublicDataset
            ? 'High-severity historical dataset records flagged for advisory research review (not live threats).'
            : 'Unresolved high-severity incidents requiring prioritized triage or containment.'
        }
        originNote={`${scopePrefix} · Priority Triage`}
        tone={summary.criticalAndHighCount > 0 ? 'critical' : 'healthy'}
        icon={ShieldAlert}
        onClick={onFilterCriticalHigh}
        actionLabel="Filter Critical"
      />

      <KpiMetricCard
        title="Linked Detections"
        value={summary.totalLinkedDetections}
        description={
          isPublicDataset
            ? 'Historical public dataset detections correlated to advisory review dossiers.'
            : 'Rule-based detection alerts correlated to active or historical dossiers.'
        }
        originNote={`${scopePrefix} · Detection Correlation`}
        tone="ai"
        icon={Link2}
        onClick={onFilterActive}
        actionLabel="Active Cases"
      />

      <KpiMetricCard
        title="Resolved / Closed Cases"
        value={summary.resolvedAndClosedCount}
        description={
          isPublicDataset
            ? 'Completed historical dataset reviews with documented advisory findings.'
            : 'Completed investigations with documented findings and resolution summaries.'
        }
        originNote={`${scopePrefix} · Governance Archive`}
        tone="healthy"
        icon={CheckCircle2}
        onClick={onFilterResolvedClosed}
        actionLabel="View Resolved"
      />
    </div>
  );
}
