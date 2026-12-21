import { useCallback, useEffect, useState } from 'react';
import { LoginModal } from './components/auth/LoginModal';
import { AppShell } from './components/layout/AppShell';
import { resolveModuleFromHash } from './config/navigation';
import { AuthProvider, useAuth } from './context/AuthContext';
import { AuditReportingPage } from './pages/AuditReportingPage';
import { DashboardPage } from './pages/DashboardPage';
import { DatasetImportsPage } from './pages/DatasetImportsPage';
import { IncidentInvestigationPage } from './pages/IncidentInvestigationPage';
import { SecurityAnalyticsPage } from './pages/SecurityAnalyticsPage';
import { ThreatDetectionPage } from './pages/ThreatDetectionPage';
import { ThreatIntelligencePage } from './pages/ThreatIntelligencePage';
import { ZeroDaySandboxPage } from './pages/ZeroDaySandboxPage';
import { sentinelApi } from './services/apiClient';
import type { ModuleId, NotificationItem } from './shared/types/security';

function SentinelAppShell() {
  const { hasPermission, handleAuthError } = useAuth();
  const canAcknowledgeNotifications = hasPermission('notifications:write');

  const [activeModule, setActiveModule] = useState<ModuleId>(() =>
    resolveModuleFromHash(window.location.hash),
  );
  const [focusedIncidentId, setFocusedIncidentId] = useState<string | null>(null);
  const [focusedDetectionId, setFocusedDetectionId] = useState<string | null>(null);
  const [focusedIndicatorId, setFocusedIndicatorId] = useState<string | null>(null);
  const [focusedSandboxInvestigationId, setFocusedSandboxInvestigationId] = useState<string | null>(
    null,
  );
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);

  const handleSelectModule = useCallback(
    (
      id: ModuleId,
      options?: {
        incidentId?: string;
        detectionId?: string;
        indicatorId?: string;
        sandboxInvestigationId?: string;
      },
    ) => {
      setFocusedIncidentId(options?.incidentId ?? null);
      setFocusedDetectionId(options?.detectionId ?? null);
      setFocusedIndicatorId(options?.indicatorId ?? null);
      setFocusedSandboxInvestigationId(options?.sandboxInvestigationId ?? null);
      setActiveModule(id);
      const targetHash = `#${id}`;
      if (window.location.hash !== targetHash) {
        window.history.pushState(null, '', targetHash);
      }
    },
    [],
  );

  useEffect(() => {
    const onHashChange = () => {
      setActiveModule(resolveModuleFromHash(window.location.hash));
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const fetchNotifications = useCallback((signal?: AbortSignal) => {
    sentinelApi
      .getNotifications(signal)
      .then((notifRes) => {
        if (!signal?.aborted) {
          setNotifications(notifRes.data);
        }
      })
      .catch(() => {
        // Non-blocking notification refresh
      });
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    fetchNotifications(controller.signal);
    return () => controller.abort();
  }, [fetchNotifications]);

  const handleMarkNotificationRead = useCallback(
    async (id: string) => {
      if (!canAcknowledgeNotifications) {
        return;
      }
      try {
        await sentinelApi.markNotificationRead(id);
        setNotifications((prev) =>
          prev.map((item) => (item.id === id ? { ...item, read: true } : item)),
        );
      } catch (err) {
        handleAuthError(err, 'Unable to acknowledge notification.');
      }
    },
    [canAcknowledgeNotifications, handleAuthError],
  );

  const handleMarkAllNotificationsRead = useCallback(async () => {
    if (!canAcknowledgeNotifications) {
      return;
    }
    try {
      const response = await sentinelApi.markAllNotificationsRead();
      setNotifications(response.data);
    } catch (err) {
      handleAuthError(err, 'Unable to mark notifications as read.');
    }
  }, [canAcknowledgeNotifications, handleAuthError]);

  const renderActiveModule = () => {
    switch (activeModule) {
      case 'dashboard':
        return <DashboardPage onNavigate={handleSelectModule} />;
      case 'threat-detection':
        return (
          <ThreatDetectionPage
            initialDetectionId={focusedDetectionId}
            onNavigate={handleSelectModule}
            onNotificationsRefresh={() => fetchNotifications()}
          />
        );
      case 'incident-investigation':
        return (
          <IncidentInvestigationPage
            initialIncidentId={focusedIncidentId}
            onNavigate={handleSelectModule}
            onNotificationsRefresh={() => fetchNotifications()}
          />
        );
      case 'threat-intelligence':
        return (
          <ThreatIntelligencePage
            initialIndicatorId={focusedIndicatorId}
            onNavigate={handleSelectModule}
            onNotificationsRefresh={() => fetchNotifications()}
          />
        );
      case 'security-analytics':
        return <SecurityAnalyticsPage onNavigate={handleSelectModule} />;
      case 'audit-reporting':
        return <AuditReportingPage onNavigate={handleSelectModule} />;
      case 'dataset-imports':
        return <DatasetImportsPage />;
      case 'zero-day-sandbox':
        return (
          <ZeroDaySandboxPage
            initialInvestigationId={focusedSandboxInvestigationId}
            onNavigate={handleSelectModule}
            onNotificationsRefresh={() => fetchNotifications()}
          />
        );
      default:
        return <DashboardPage onNavigate={handleSelectModule} />;
    }
  };

  return (
    <>
      <AppShell
        activeModule={activeModule}
        onSelectModule={handleSelectModule}
        notifications={notifications}
        onMarkNotificationRead={handleMarkNotificationRead}
        onMarkAllNotificationsRead={handleMarkAllNotificationsRead}
      >
        {renderActiveModule()}
      </AppShell>
      <LoginModal />
    </>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <SentinelAppShell />
    </AuthProvider>
  );
}
