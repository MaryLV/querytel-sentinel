import { useCallback, useEffect, useRef, useState } from 'react';
import { sentinelApi } from '../services/apiClient';
import type {
  DetectionRule,
  Incident,
  PlatformHealth,
  PlatformOverview,
  SandboxScan,
  SecurityEvent,
  ThreatIndicator,
} from '../shared/types/security';

export interface DashboardBundle {
  health: PlatformHealth;
  overview: PlatformOverview;
  events: SecurityEvent[];
  rules: DetectionRule[];
  incidents: Incident[];
  indicators: ThreatIndicator[];
  sandboxScans: SandboxScan[];
}

export function useDashboardData() {
  const [data, setData] = useState<DashboardBundle | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [reloadToken, setReloadToken] = useState<number>(0);
  const hasLoadedRef = useRef(false);

  const refresh = useCallback(() => {
    setReloadToken((prev) => prev + 1);
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    if (hasLoadedRef.current) {
      setRefreshing(true);
    } else {
      setLoading(true);
    }
    setError(null);

    Promise.all([
      sentinelApi.getHealth(controller.signal),
      sentinelApi.getOverview(controller.signal),
      sentinelApi.getEvents({ origin: 'SIMULATED' }, controller.signal),
      sentinelApi.getDetectionRules(controller.signal),
      sentinelApi.getIncidentsWorkspace({ origin: 'SIMULATED' }, controller.signal),
      sentinelApi.getThreatIndicators(undefined, controller.signal),
      sentinelApi.getSandboxScans(undefined, controller.signal),
    ])
      .then(
        ([
          healthRes,
          overviewRes,
          eventsRes,
          rulesRes,
          incidentsRes,
          indicatorsRes,
          sandboxRes,
        ]) => {
          if (controller.signal.aborted) {
            return;
          }
          setData({
            health: healthRes.data,
            overview: overviewRes.data,
            events: eventsRes.data,
            rules: rulesRes.data,
            incidents: incidentsRes.data.incidents,
            indicators: indicatorsRes.data,
            sandboxScans: sandboxRes.data,
          });
          hasLoadedRef.current = true;
          setLastUpdated(new Date());
          setLoading(false);
          setRefreshing(false);
        },
      )
      .catch((err: unknown) => {
        if (controller.signal.aborted) {
          return;
        }
        const message =
          err instanceof Error
            ? err.message
            : 'Unable to load Security Operations Center telemetry.';
        setError(message);
        setLoading(false);
        setRefreshing(false);
      });

    return () => controller.abort();
  }, [reloadToken]);

  return { data, loading, refreshing, error, lastUpdated, refresh };
}
