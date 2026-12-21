import { AlertTriangle, Eye, LogIn, X } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { useAuth } from '../../context/AuthContext';
import type { ModuleId, NotificationItem } from '../../shared/types/security';
import { Sidebar } from './Sidebar';
import { TopBar } from './TopBar';

interface AppShellProps {
  activeModule: ModuleId;
  onSelectModule: (id: ModuleId) => void;
  notifications: NotificationItem[];
  onMarkNotificationRead: (id: string) => void;
  onMarkAllNotificationsRead: () => void;
  children: ReactNode;
}

export function AppShell({
  activeModule,
  onSelectModule,
  notifications,
  onMarkNotificationRead,
  onMarkAllNotificationsRead,
  children,
}: AppShellProps) {
  const { status, authNotice, clearAuthNotice, openLoginModal } = useAuth();
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  return (
    <div className="min-h-screen bg-[#0B1220] text-[#E6EDF7] flex">
      <Sidebar
        activeModule={activeModule}
        onSelectModule={onSelectModule}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((prev) => !prev)}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        <TopBar
          activeModule={activeModule}
          onSelectModule={onSelectModule}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          notifications={notifications}
          onMarkNotificationRead={onMarkNotificationRead}
          onMarkAllNotificationsRead={onMarkAllNotificationsRead}
        />

        {status === 'visitor' && (
          <div className="border-b border-[#263449] bg-[#0E1729] px-4 sm:px-6 lg:px-8 py-2">
            <div className="max-w-[1440px] mx-auto flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex items-center gap-2 text-[#94A3B8]">
                <Eye className="w-3.5 h-3.5 text-[#38BDF8] shrink-0" />
                <span>
                  <span className="font-medium text-[#E6EDF7]">Read-Only Visitor Mode</span> — You
                  can explore public SOC dashboards and demonstration data without signing in.
                  Analyst sign-in is required for changes, audits, imports, and exports.
                </span>
              </div>
              <button
                type="button"
                onClick={() => openLoginModal()}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-[#38BDF8]/40 bg-[#38BDF8]/10 text-[#38BDF8] hover:bg-[#38BDF8]/20 text-[11px] font-medium transition-colors cursor-pointer shrink-0"
              >
                <LogIn className="w-3 h-3" />
                <span>Analyst Sign In</span>
              </button>
            </div>
          </div>
        )}

        {authNotice && (
          <div className="border-b border-[#F59E0B]/30 bg-[#F59E0B]/10 px-4 sm:px-6 lg:px-8 py-2">
            <div className="max-w-[1440px] mx-auto flex items-center justify-between gap-3 text-xs text-[#FDE68A]">
              <div className="flex items-center gap-2 min-w-0">
                <AlertTriangle className="w-3.5 h-3.5 text-[#F59E0B] shrink-0" />
                <span className="truncate">{authNotice}</span>
              </div>
              <button
                type="button"
                onClick={clearAuthNotice}
                aria-label="Dismiss authentication notice"
                className="p-1 rounded text-[#FDE68A]/80 hover:text-[#FEF3C7] cursor-pointer shrink-0"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        )}

        <main className="flex-1 px-4 sm:px-6 lg:px-8 py-6">
          <div className="max-w-[1440px] mx-auto">{children}</div>
        </main>
      </div>
    </div>
  );
}
