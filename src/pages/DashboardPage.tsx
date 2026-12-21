import {
  Activity,
  AlertOctagon,
  Database,
  Info,
  Radar,
  Server,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { useMemo, useState } from 'react';
import { AiShieldStatusPanel } from '../components/dashboard/AiShieldStatusPanel';
import { AttackVectorPanel } from '../components/dashboard/AttackVectorPanel';
import { CriticalIncidentsPanel } from '../components/dashboard/CriticalIncidentsPanel';
import { DashboardHeader } from '../components/dashboard/DashboardHeader';
import { FirewallActivityPanel } from '../components/dashboard/FirewallActivityPanel';
import { HistoricalDatasetSummarySection } from '../components/dashboard/HistoricalDatasetSummarySection';
import { InfrastructureHealthPanel } from '../components/dashboard/InfrastructureHealthPanel';
import { KpiMetricCard } from '../components/dashboard/KpiMetricCard';
import { SecurityEventTimeline } from '../components/dashboard/SecurityEventTimeline';
import { SeverityDistributionChart } from '../components/dashboard/SeverityDistributionChart';
import { ThreatTrendChart } from '../components/dashboard/ThreatTrendChart';
import { ContentPanel } from '../components/ui/ContentPanel';
import { ErrorState, LoadingState } from '../components/ui/StateViews';
import { useDashboardData } from '../hooks/useDashboardData';
import type { ModuleId } from '../shared/types/security';
import {
  buildAttackVectorDistribution,
  buildFirewallActivitySummary,
  buildSeverityDistribution,
  buildThreatTrendSeries,
  filterEventsByTimeRange,
  sortIncidentsByPriority,
  type TimeRangeKey,
} from '../utils/dashboardMetrics';

interface DashboardPageProps {
  onNavigate: (id: ModuleId, options?: { incidentId?: string }) => void;
}

export function DashboardPage({ onNavigate }: DashboardPageProps) {
  const { data, loading, refreshing, error, lastUpdated, refresh } = useDashboardData();
  const [timeRange, setTimeRange] = useState<TimeRangeKey>('7d');
  const [timelineSeverity, setTimelineSeverity] = useState<string>('all');

  const derived = useMemo(() => {
    if (!data) {
      return null;
    }

    // Defensive guard: operational dashboard metrics remain strictly SIMULATED-only
    const simulatedEvents = data.events.filter((evt) => evt.origin === 'SIMULATED');
    const simulatedIncidents = data.incidents.filter((inc) => inc.origin === 'SIMULATED');

    const { filteredEvents, anchorTimestamp } = filterEventsByTimeRange(
      simulatedEvents,
      timeRange,
    );

    const openIncidents = simulatedIncidents.filter(
      (inc) => inc.status !== 'closed' && inc.status !== 'resolved',
    );
    const criticalEventsCount = filteredEvents.filter(
      (event) => event.severity === 'critical',
    ).length;
    const criticalIncidentsCount = openIncidents.filter(
      (inc) => inc.severity === 'critical',
    ).length;
    const blockedEventsCount = filteredEvents.filter(
      (event) => event.disposition === 'blocked',
    ).length;
    const activeIndicatorsCount = data.indicators.filter((ioc) => ioc.active).length;

    const trendSeries = buildThreatTrendSeries(filteredEvents, timeRange);
    const severityDistribution = buildSeverityDistribution(filteredEvents);
    const attackVectors = buildAttackVectorDistribution(filteredEvents);
    const firewallSummary = buildFirewallActivitySummary(
      filteredEvents,
      data.indicators,
      timeRange,
    );
    const prioritizedIncidents = sortIncidentsByPriority(openIncidents);

    return {
      simulatedEvents,
      filteredEvents,
      anchorTimestamp,
      openIncidentsCount: openIncidents.length,
      criticalEventsCount,
      criticalIncidentsCount,
      blockedEventsCount,
      activeIndicatorsCount,
      trendSeries,
      severityDistribution,
      attackVectors,
      firewallSummary,
      prioritizedIncidents,
    };
  }, [data, timeRange]);

  return (
    <div>
      <DashboardHeader
        timeRange={timeRange}
        onTimeRangeChange={setTimeRange}
        onRefresh={refresh}
        isRefreshing={refreshing}
        lastUpdated={lastUpdated}
        anchorTimestamp={derived?.anchorTimestamp ?? null}
      />

      {loading && (
        <ContentPanel>
          <LoadingState rows={8} label="Loading Security Operations Center telemetry..." />
        </ContentPanel>
      )}

      {!loading && error && (
        <ContentPanel>
          <ErrorState
            title="Unable to load SOC dashboard telemetry"
            message={error}
            onRetry={refresh}
          />
        </ContentPanel>
      )}

      {!loading && !error && data && derived && (
        <div className="space-y-6">
          {/* Simulated dataset boundary banner */}
          <div className="px-4 py-3 rounded-lg bg-[#111C2E] border border-[#263449] flex items-start gap-3">
            <Info className="w-4 h-4 text-[#06B6D4] mt-0.5 shrink-0" aria-hidden="true" />
            <p className="text-xs text-[#94A3B8] leading-relaxed">
              <span className="font-mono text-[#06B6D4] font-medium">SIMULATED DATA MODE:</span>{' '}
              All operational KPIs, event telemetry, firewall activity, detection rule hits, and
              incident records shown below are strictly scoped to the SIMULATED backend corpus.
              Imported historical public datasets are kept separate in the Historical Dataset
              Summary section below. No live infrastructure is being monitored.
            </p>
          </div>

          {/* 6 Security KPI Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-4">
            <KpiMetricCard
              title="Active Incidents"
              value={derived.openIncidentsCount}
              description={`${derived.criticalIncidentsCount} critical priority active`}
              originNote="SIMULATED · Incidents"
              tone={derived.criticalIncidentsCount > 0 ? 'critical' : 'active'}
              icon={ShieldAlert}
              onClick={() => onNavigate('incident-investigation')}
              actionLabel="Investigate"
            />

            <KpiMetricCard
              title="Total Security Events"
              value={derived.filteredEvents.length}
              description={`Of ${derived.simulatedEvents.length} total simulated events`}
              originNote={`SIMULATED · ${timeRange.toUpperCase()}`}
              tone="info"
              icon={Radar}
              onClick={() => onNavigate('threat-detection')}
              actionLabel="Stream"
            />

            <KpiMetricCard
              title="Critical Threats"
              value={derived.criticalEventsCount}
              description={`${derived.criticalIncidentsCount} critical active incident`}
              originNote="SIMULATED · Critical"
              tone={derived.criticalEventsCount > 0 ? 'critical' : 'healthy'}
              icon={AlertOctagon}
              onClick={() => onNavigate('threat-detection')}
              actionLabel="Review"
            />

            <KpiMetricCard
              title="Blocked Threats"
              value={derived.blockedEventsCount}
              description="Simulated policy & egress blocks"
              originNote="SIMULATED · Enforcement"
              tone="blocked"
              icon={ShieldCheck}
              onClick={() => onNavigate('threat-detection')}
              actionLabel="Inspect"
            />

            <KpiMetricCard
              title="Threat Indicators"
              value={derived.activeIndicatorsCount}
              description="Active IOCs in simulated corpus"
              originNote="SIMULATED · Intel"
              tone="externalIntel"
              icon={Activity}
              onClick={() => onNavigate('threat-intelligence')}
              actionLabel="IOC Feed"
            />

            <KpiMetricCard
              title="System Health"
              value={data.health.status === 'operational' ? 'Operational' : 'Degraded'}
              description="Express API healthy · Sim. mode"
              originNote="LIVE API /health"
              tone={data.health.status === 'operational' ? 'healthy' : 'high'}
              icon={Server}
              onClick={() => onNavigate('audit-reporting')}
              actionLabel="Audit Log"
            />
          </div>

          {/* Primary Analytics Charts: Threat Trend & Severity Distribution */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
            <div className="lg:col-span-7">
              <ThreatTrendChart
                data={derived.trendSeries}
                timeRange={timeRange}
                eventCount={derived.filteredEvents.length}
              />
            </div>
            <div className="lg:col-span-5">
              <SeverityDistributionChart
                slices={derived.severityDistribution.slices}
                countedTotal={derived.severityDistribution.countedTotal}
                infoCount={derived.severityDistribution.infoCount}
              />
            </div>
          </div>

          {/* Attack Vector & Simulated Firewall Activity */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
            <div className="lg:col-span-6">
              <AttackVectorPanel
                vectors={derived.attackVectors}
                onOpenThreatDetection={() => onNavigate('threat-detection')}
              />
            </div>
            <div className="lg:col-span-6">
              <FirewallActivityPanel summary={derived.firewallSummary} />
            </div>
          </div>

          {/* Infrastructure Health, AI Shield Status & Critical Incident Highlights */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            <div className="lg:col-span-4">
              <InfrastructureHealthPanel
                health={data.health}
                events={derived.simulatedEvents}
              />
            </div>
            <div className="lg:col-span-4">
              <AiShieldStatusPanel
                rules={data.rules}
                events={derived.filteredEvents}
                sandboxScans={data.sandboxScans}
                onOpenThreatDetection={() => onNavigate('threat-detection')}
              />
            </div>
            <div className="lg:col-span-4">
              <CriticalIncidentsPanel
                incidents={derived.prioritizedIncidents}
                onInspectIncident={(incidentId) =>
                  onNavigate('incident-investigation', { incidentId })
                }
                onOpenAllIncidents={() => onNavigate('incident-investigation')}
              />
            </div>
          </div>

          {/* Recent Security Event Timeline */}
          <SecurityEventTimeline
            events={derived.filteredEvents}
            severityFilter={timelineSeverity}
            onSeverityFilterChange={setTimelineSeverity}
            onOpenThreatDetection={() => onNavigate('threat-detection')}
          />

          {/* Compact Data Origin Footer Note */}
          <div className="flex flex-wrap items-center justify-between gap-2 pt-2 text-[11px] text-[#94A3B8]">
            <span className="flex items-center gap-1.5 font-mono">
              <Database className="w-3 h-3 text-[#06B6D4]" aria-hidden="true" />
              <span>
                Operational scope: SIMULATED ({derived.simulatedEvents.length} events ·{' '}
                {derived.openIncidentsCount} active incidents) · Imported historical datasets are
                tracked separately below
              </span>
            </span>
            <span>Querytel Sentinel · SOC Operational Dashboard (SIMULATED)</span>
          </div>
        </div>
      )}

      {/* Separate Historical Public Dataset Summary Section (independent lifecycle & error handling) */}
      <div className="mt-6">
        <HistoricalDatasetSummarySection onNavigate={onNavigate} />
      </div>
    </div>
  );
}
