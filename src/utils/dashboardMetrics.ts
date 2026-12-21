import { CATEGORY_COLORS, SEVERITY_COLORS } from '../config/theme';
import type {
  Incident,
  SecurityEvent,
  SeverityLevel,
  ThreatIndicator,
} from '../shared/types/security';

export type TimeRangeKey = '6h' | '24h' | '7d' | 'all';

const RANGE_HOURS: Record<Exclude<TimeRangeKey, 'all'>, number> = {
  '6h': 6,
  '24h': 24,
  '7d': 24 * 7,
};

export interface ThreatTrendPoint {
  label: string;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

export interface SeveritySlice {
  severity: Exclude<SeverityLevel, 'info'>;
  label: string;
  count: number;
  color: string;
}

export interface AttackVectorItem {
  category: SecurityEvent['category'];
  label: string;
  count: number;
  percentage: number;
  color: string;
}

export interface FirewallTrafficPoint {
  label: string;
  allowed: number;
  blocked: number;
  flagged: number;
}

export interface FirewallActivitySummary {
  allowedCount: number;
  blockedCount: number;
  suspiciousTrafficCount: number;
  networkIndicatorsCount: number;
  trafficSeries: FirewallTrafficPoint[];
}

export function getDatasetAnchorTimestamp(events: SecurityEvent[]): string | null {
  if (events.length === 0) {
    return null;
  }
  let maxMs = 0;
  let maxIso = events[0].timestamp;
  for (const event of events) {
    const ms = Date.parse(event.timestamp);
    if (!Number.isNaN(ms) && ms > maxMs) {
      maxMs = ms;
      maxIso = event.timestamp;
    }
  }
  return maxIso;
}

export function filterEventsByTimeRange(
  events: SecurityEvent[],
  timeRange: TimeRangeKey,
): { filteredEvents: SecurityEvent[]; anchorTimestamp: string | null } {
  const anchorTimestamp = getDatasetAnchorTimestamp(events);
  if (!anchorTimestamp || timeRange === 'all') {
    return {
      filteredEvents: [...events].sort(
        (a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp),
      ),
      anchorTimestamp,
    };
  }

  const anchorMs = Date.parse(anchorTimestamp);
  const cutoffMs = anchorMs - RANGE_HOURS[timeRange] * 60 * 60 * 1000;

  const filteredEvents = events
    .filter((event) => Date.parse(event.timestamp) >= cutoffMs)
    .sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));

  return { filteredEvents, anchorTimestamp };
}

function formatBucketKey(isoTimestamp: string, timeRange: TimeRangeKey): {
  sortKey: number;
  label: string;
} {
  const date = new Date(isoTimestamp);
  if (timeRange === '6h' || timeRange === '24h') {
    const hourDate = new Date(
      Date.UTC(
        date.getUTCFullYear(),
        date.getUTCMonth(),
        date.getUTCDate(),
        date.getUTCHours(),
      ),
    );
    const monthDay = hourDate.toLocaleDateString('en-US', {
      month: 'short',
      day: '2-digit',
      timeZone: 'UTC',
    });
    const hh = String(hourDate.getUTCHours()).padStart(2, '0');
    return {
      sortKey: hourDate.getTime(),
      label: timeRange === '6h' ? `${hh}:00Z` : `${monthDay} ${hh}:00`,
    };
  }

  const dayDate = new Date(
    Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate()),
  );
  return {
    sortKey: dayDate.getTime(),
    label: dayDate.toLocaleDateString('en-US', {
      month: 'short',
      day: '2-digit',
      timeZone: 'UTC',
    }),
  };
}

export function buildThreatTrendSeries(
  events: SecurityEvent[],
  timeRange: TimeRangeKey,
): ThreatTrendPoint[] {
  const buckets = new Map<number, ThreatTrendPoint>();

  for (const event of events) {
    const { sortKey, label } = formatBucketKey(event.timestamp, timeRange);
    const current = buckets.get(sortKey) ?? {
      label,
      total: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    };
    current.total += 1;
    if (event.severity === 'critical') current.critical += 1;
    else if (event.severity === 'high') current.high += 1;
    else if (event.severity === 'medium') current.medium += 1;
    else if (event.severity === 'low') current.low += 1;

    buckets.set(sortKey, current);
  }

  return Array.from(buckets.entries())
    .sort(([a], [b]) => a - b)
    .map(([, value]) => value);
}

export function buildSeverityDistribution(events: SecurityEvent[]): {
  slices: SeveritySlice[];
  infoCount: number;
  countedTotal: number;
} {
  const counts: Record<SeverityLevel, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };

  for (const event of events) {
    counts[event.severity] += 1;
  }

  const slices: SeveritySlice[] = [
    {
      severity: 'critical',
      label: 'Critical',
      count: counts.critical,
      color: SEVERITY_COLORS.critical,
    },
    {
      severity: 'high',
      label: 'High',
      count: counts.high,
      color: SEVERITY_COLORS.high,
    },
    {
      severity: 'medium',
      label: 'Medium',
      count: counts.medium,
      color: SEVERITY_COLORS.medium,
    },
    {
      severity: 'low',
      label: 'Low',
      count: counts.low,
      color: SEVERITY_COLORS.low,
    },
  ];

  const countedTotal = counts.critical + counts.high + counts.medium + counts.low;
  return { slices, infoCount: counts.info, countedTotal };
}

const CATEGORY_LABELS: Record<SecurityEvent['category'], string> = {
  network_anomaly: 'Network Anomalies & Lateral Probes',
  authentication: 'Suspicious Authentication & Token Replay',
  endpoint_execution: 'Suspicious Script & Endpoint Execution',
  data_exfiltration: 'DNS Anomalies & Exfiltration',
  policy_violation: 'TLS & Policy Compliance Events',
};

export function buildAttackVectorDistribution(events: SecurityEvent[]): AttackVectorItem[] {
  if (events.length === 0) {
    return [];
  }

  const counts = new Map<SecurityEvent['category'], number>();
  for (const event of events) {
    counts.set(event.category, (counts.get(event.category) ?? 0) + 1);
  }

  return Array.from(counts.entries())
    .filter(([, count]) => count > 0)
    .map(([category, count]) => ({
      category,
      label: CATEGORY_LABELS[category],
      count,
      percentage: Math.round((count / events.length) * 100),
      color: CATEGORY_COLORS[category],
    }))
    .sort((a, b) => b.count - a.count);
}

export function buildFirewallActivitySummary(
  events: SecurityEvent[],
  indicators: ThreatIndicator[],
  timeRange: TimeRangeKey,
): FirewallActivitySummary {
  let allowedCount = 0;
  let blockedCount = 0;
  let suspiciousTrafficCount = 0;

  const buckets = new Map<number, FirewallTrafficPoint>();

  for (const event of events) {
    const disposition = event.disposition ?? 'flagged';
    if (disposition === 'allowed') allowedCount += 1;
    else if (disposition === 'blocked') blockedCount += 1;

    if (
      disposition === 'flagged' ||
      ((event.category === 'network_anomaly' || event.category === 'data_exfiltration') &&
        event.severity !== 'info')
    ) {
      suspiciousTrafficCount += 1;
    }

    const { sortKey, label } = formatBucketKey(event.timestamp, timeRange);
    const point = buckets.get(sortKey) ?? {
      label,
      allowed: 0,
      blocked: 0,
      flagged: 0,
    };
    if (disposition === 'allowed') point.allowed += 1;
    else if (disposition === 'blocked') point.blocked += 1;
    else point.flagged += 1;
    buckets.set(sortKey, point);
  }

  const networkIndicatorsCount = indicators.filter(
    (ioc) =>
      ioc.active &&
      (ioc.type === 'ipv4' ||
        ioc.type === 'ipv6' ||
        ioc.type === 'ip' ||
        ioc.type === 'domain' ||
        ioc.type === 'url'),
  ).length;

  return {
    allowedCount,
    blockedCount,
    suspiciousTrafficCount,
    networkIndicatorsCount,
    trafficSeries: Array.from(buckets.entries())
      .sort(([a], [b]) => a - b)
      .map(([, point]) => point),
  };
}

const SEVERITY_RANK: Record<SeverityLevel, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

export function sortIncidentsByPriority(incidents: Incident[]): Incident[] {
  return [...incidents].sort((a, b) => {
    const aActive = a.status !== 'closed' && a.status !== 'resolved' ? 0 : 1;
    const bActive = b.status !== 'closed' && b.status !== 'resolved' ? 0 : 1;
    if (aActive !== bActive) return aActive - bActive;

    const sevDiff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (sevDiff !== 0) return sevDiff;

    return Date.parse(b.updatedAt) - Date.parse(a.updatedAt);
  });
}
