import { Bell, CheckCheck, ChevronDown, Eye, LogIn, LogOut, Menu, ShieldCheck } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { getModuleById } from '../../config/navigation';
import { useAuth } from '../../context/AuthContext';
import { ANALYST_ROLE_LABELS } from '../../shared/types/auth';
import type { ModuleId, NotificationItem } from '../../shared/types/security';
import { SeverityIndicator } from '../ui/StatusIndicators';

interface TopBarProps {
  activeModule: ModuleId;
  onSelectModule: (id: ModuleId) => void;
  onOpenMobileMenu: () => void;
  notifications: NotificationItem[];
  onMarkNotificationRead: (id: string) => void;
  onMarkAllNotificationsRead: () => void;
}

export function TopBar({
  activeModule,
  onSelectModule,
  onOpenMobileMenu,
  notifications,
  onMarkNotificationRead,
  onMarkAllNotificationsRead,
}: TopBarProps) {
  const { authenticated, status, analyst, hasPermission, openLoginModal, logout } = useAuth();
  const canWriteNotifications = hasPermission('notifications:write');

  const currentModule = getModuleById(activeModule);
  const unreadCount = notifications.filter((item) => !item.read).length;

  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);
  const [avatarError, setAvatarError] = useState(false);
  const [signingOut, setSigningOut] = useState(false);

  const notifRef = useRef<HTMLDivElement>(null);
  const profileRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const handleOutside = (event: MouseEvent) => {
      const target = event.target as Node;
      if (notifRef.current && !notifRef.current.contains(target)) {
        setNotificationsOpen(false);
      }
      if (profileRef.current && !profileRef.current.contains(target)) {
        setProfileOpen(false);
      }
    };
    const handleEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setNotificationsOpen(false);
        setProfileOpen(false);
      }
    };
    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleEscape);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleEscape);
    };
  }, []);

  const initials = analyst
    ? analyst.name
        .split(' ')
        .map((part) => part[0])
        .join('')
        .slice(0, 2)
    : 'V';

  const roleLabel = analyst ? ANALYST_ROLE_LABELS[analyst.role] ?? analyst.role : 'Visitor';

  const handleSignOut = async () => {
    setSigningOut(true);
    try {
      await logout();
      setProfileOpen(false);
    } finally {
      setSigningOut(false);
    }
  };

  return (
    <header className="sticky top-0 z-30 h-16 bg-[#111C2E]/95 backdrop-blur-sm border-b border-[#263449] px-4 sm:px-6 flex items-center justify-between gap-4">
      {/* Left: mobile drawer button + contextual breadcrumb */}
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          className="lg:hidden p-2 -ml-1 rounded-md text-[#94A3B8] hover:text-[#E6EDF7] hover:bg-[#19263D] transition-colors cursor-pointer"
          aria-label="Open navigation sidebar"
        >
          <Menu className="w-5 h-5" />
        </button>

        <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-xs sm:text-sm min-w-0">
          <span className="text-[#94A3B8] whitespace-nowrap hidden sm:inline">
            Querytel Sentinel
          </span>
          <span className="text-[#263449] hidden sm:inline" aria-hidden="true">
            /
          </span>
          <span className="font-display font-medium text-[#E6EDF7] truncate">
            {currentModule.label}
          </span>
        </nav>
      </div>

      {/* Right: notification indicator + session / auth controls */}
      <div className="flex items-center gap-3 shrink-0">
        {/* Notifications popover */}
        <div className="relative" ref={notifRef}>
          <button
            type="button"
            onClick={() => {
              setNotificationsOpen((prev) => !prev);
              setProfileOpen(false);
            }}
            aria-expanded={notificationsOpen}
            aria-label={`Notifications (${unreadCount} unread)`}
            className="relative p-2 rounded-md border border-[#263449] bg-[#0B1220] text-[#94A3B8] hover:text-[#E6EDF7] hover:border-[#38BDF8]/50 transition-colors cursor-pointer"
          >
            <Bell className="w-4 h-4" />
            {unreadCount > 0 && (
              <span className="absolute -top-1 -right-1 min-w-[18px] h-[18px] px-1 rounded-full bg-[#EF4444] text-[#0B1220] font-mono text-[10px] font-semibold flex items-center justify-center tabular-nums">
                {unreadCount}
              </span>
            )}
          </button>

          {notificationsOpen && (
            <div
              role="dialog"
              aria-label="Simulated notifications"
              className="absolute right-0 mt-2 w-80 sm:w-96 bg-[#111C2E] border border-[#263449] rounded-lg shadow-xl overflow-hidden z-40"
            >
              <div className="px-4 py-3 border-b border-[#263449] flex items-center justify-between gap-2">
                <div>
                  <h3 className="font-display text-xs font-semibold text-[#E6EDF7]">
                    Simulated Alert Notifications
                  </h3>
                  <p className="text-[11px] text-[#94A3B8]">
                    {unreadCount} unread · Origin: <span className="text-[#06B6D4] font-mono">SIMULATED</span>
                  </p>
                </div>
                {unreadCount > 0 && canWriteNotifications && (
                  <button
                    type="button"
                    onClick={onMarkAllNotificationsRead}
                    className="inline-flex items-center gap-1 text-[11px] font-medium text-[#38BDF8] hover:text-[#E6EDF7] cursor-pointer whitespace-nowrap"
                  >
                    <CheckCheck className="w-3.5 h-3.5" />
                    <span>Mark all read</span>
                  </button>
                )}
              </div>

              <div className="max-h-80 overflow-y-auto divide-y divide-[#263449]">
                {notifications.length === 0 ? (
                  <p className="px-4 py-6 text-xs text-[#94A3B8] text-center">
                    No simulated notifications in queue.
                  </p>
                ) : (
                  notifications.map((item) => (
                    <div
                      key={item.id}
                      className={`px-4 py-3 transition-colors ${
                        item.read ? 'bg-transparent opacity-75' : 'bg-[#0B1220]/50'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2 mb-1">
                        <SeverityIndicator severity={item.severity} />
                        <span className="font-mono text-[11px] text-[#94A3B8] tabular-nums">
                          {new Date(item.timestamp).toLocaleTimeString([], {
                            hour: '2-digit',
                            minute: '2-digit',
                          })}
                        </span>
                      </div>
                      <button
                        type="button"
                        onClick={() => {
                          onSelectModule(item.moduleId);
                          if (!item.read && canWriteNotifications) {
                            onMarkNotificationRead(item.id);
                          }
                          setNotificationsOpen(false);
                        }}
                        className="text-left w-full group cursor-pointer"
                      >
                        <p className="text-xs font-medium text-[#E6EDF7] group-hover:text-[#38BDF8] transition-colors">
                          {item.title}
                        </p>
                        <p className="text-[11px] text-[#94A3B8] mt-0.5 leading-relaxed">
                          {item.message}
                        </p>
                      </button>
                      {!item.read && canWriteNotifications && (
                        <div className="mt-2 flex justify-end">
                          <button
                            type="button"
                            onClick={() => onMarkNotificationRead(item.id)}
                            className="text-[11px] text-[#38BDF8] hover:text-[#E6EDF7] cursor-pointer"
                          >
                            Acknowledge
                          </button>
                        </div>
                      )}
                    </div>
                  ))
                )}
              </div>
            </div>
          )}
        </div>

        {/* Auth state / Analyst profile */}
        {authenticated && analyst ? (
          <div className="relative" ref={profileRef}>
            <button
              type="button"
              onClick={() => {
                setProfileOpen((prev) => !prev);
                setNotificationsOpen(false);
              }}
              aria-expanded={profileOpen}
              className="flex items-center gap-2.5 pl-1.5 pr-2.5 py-1 rounded-md border border-[#263449] bg-[#0B1220] hover:border-[#38BDF8]/50 transition-colors cursor-pointer"
            >
              {analyst.avatarUrl && !avatarError ? (
                <img
                  src={analyst.avatarUrl}
                  alt={analyst.name}
                  referrerPolicy="no-referrer"
                  onError={() => setAvatarError(true)}
                  className="w-7 h-7 rounded object-cover border border-[#263449] shrink-0"
                />
              ) : (
                <div className="w-7 h-7 rounded bg-[#38BDF8]/15 border border-[#38BDF8]/30 flex items-center justify-center text-[11px] font-mono font-semibold text-[#38BDF8] shrink-0">
                  {initials}
                </div>
              )}
              <div className="hidden md:block text-left leading-tight">
                <span className="block text-xs font-medium text-[#E6EDF7] whitespace-nowrap">
                  {analyst.name}
                </span>
                <span className="block text-[11px] text-[#38BDF8] whitespace-nowrap">
                  {roleLabel}
                </span>
              </div>
              <ChevronDown className="w-3.5 h-3.5 text-[#94A3B8] shrink-0" />
            </button>

            {profileOpen && (
              <div
                role="dialog"
                aria-label="Authenticated analyst session"
                className="absolute right-0 mt-2 w-72 bg-[#111C2E] border border-[#263449] rounded-lg shadow-xl overflow-hidden z-40"
              >
                <div className="p-4 border-b border-[#263449] flex items-start gap-3">
                  <div className="w-9 h-9 rounded bg-[#38BDF8]/10 border border-[#38BDF8]/30 flex items-center justify-center text-[#38BDF8] shrink-0">
                    <ShieldCheck className="w-4 h-4" />
                  </div>
                  <div className="min-w-0">
                    <p className="text-sm font-semibold text-[#E6EDF7] truncate">
                      {analyst.name}
                    </p>
                    <p className="text-xs text-[#38BDF8] truncate">{roleLabel}</p>
                    <p className="font-mono text-[11px] text-[#94A3B8] mt-1 truncate">
                      {analyst.email}
                    </p>
                  </div>
                </div>
                <div className="p-4 space-y-2.5 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="text-[#94A3B8]">Shift Assignment</span>
                    <span className="text-[#E6EDF7] font-medium">
                      {analyst.shift}
                    </span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-[#94A3B8]">Session Status</span>
                    <span className="text-[#10B981] font-medium">Authenticated</span>
                  </div>
                  <div className="pt-2 border-t border-[#263449]">
                    <button
                      type="button"
                      onClick={handleSignOut}
                      disabled={signingOut}
                      className="w-full inline-flex items-center justify-center gap-2 px-3 py-2 rounded-md border border-[#263449] bg-[#0B1220] hover:border-[#EF4444]/50 hover:text-[#FCA5A5] text-[#E6EDF7] text-xs font-medium transition-colors cursor-pointer disabled:opacity-50"
                    >
                      <LogOut className="w-3.5 h-3.5" />
                      <span>{signingOut ? 'Signing out...' : 'Sign Out'}</span>
                    </button>
                  </div>
                </div>
              </div>
            )}
          </div>
        ) : (
          <div className="flex items-center gap-2">
            <span className="hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border border-[#263449] bg-[#0B1220] text-[11px] font-medium text-[#94A3B8]">
              <Eye className="w-3.5 h-3.5 text-[#38BDF8]" />
              <span>{status === 'loading' ? 'Checking session...' : 'Visitor Mode'}</span>
            </span>
            <button
              type="button"
              onClick={() => openLoginModal()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-[#38BDF8] hover:bg-[#0EA5E9] text-[#0B1220] text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap"
            >
              <LogIn className="w-3.5 h-3.5" />
              <span>Sign In</span>
            </button>
          </div>
        )}
      </div>
    </header>
  );
}
